//! AMD System Management Network (SMN) register fabric.
//!
//! Reached indirectly through host bridge `00:00.0` index/data register pairs
//! (`0x60`/`0x64`, `0xb8`/`0xbc`, `0xc4`/`0xc8`). Unmodelled registers retain
//! written values in a backing map so firmware read-modify-write sequences
//! behave consistently.

use std::collections::BTreeMap;

use femu_spi::NorFlash;

/// AMD Zen SoC generation, selecting SMU/PSP/MPIO mailbox SMN addresses,
/// CPUID identity, and EFS generation words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AmdSoc {
    /// Family 19h Model 75h (Ryzen 7040/8040, FP8).
    #[default]
    Phoenix,
    /// Family 19h Model A0h (EPYC 8004 Siena, SP6).
    Siena,
    /// Family 19h Model 11h (EPYC 9004 Genoa, SP5).
    Genoa,
    /// Family 1Ah Model 02h (EPYC 9005 Turin, SP5).
    Turin,
}

impl AmdSoc {
    /// THREAD_ENABLE on the single populated CCD in the synthetic APOB.
    /// openSIL NbioBaseReg.h (RS) and SmuInitBrh.c (Brh).
    const fn thread_enable(self) -> u32 {
        match self {
            Self::Phoenix => SMU_THREAD_ENABLE,
            Self::Siena | Self::Genoa => 0x3008_1018,
            Self::Turin => 0x203c_0020,
        }
    }

    /// EFS generation word at `EFS + 0x24` for paired SP5 flash selection.
    pub const fn efs_gen_word(self) -> Option<u32> {
        match self {
            Self::Phoenix => None,
            Self::Siena | Self::Genoa => Some(0xffff_fffe),
            Self::Turin => Some(0xffff_ffe3),
        }
    }

    /// Human-readable SoC name for trace and event logs.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Phoenix => "phoenix",
            Self::Siena => "siena",
            Self::Genoa => "genoa",
            Self::Turin => "turin",
        }
    }

    /// Primary SMU MP1 BIOS mailbox `(msg, resp, arg_base, msg_limit, version)`.
    const fn smu_mailbox(self) -> (u32, u32, u32, u32, u32) {
        match self {
            Self::Phoenix => (
                MP1_C2P_MSG,
                MP1_C2P_RESP,
                MP1_C2P_ARG_BASE,
                SMU_PHX_MSG_COUNT,
                SMU_PHX_VERSION,
            ),
            Self::Siena => (
                MP1_C2P_MSG_RS,
                MP1_C2P_RESP_RS,
                MP1_C2P_ARG_BASE_SERVER,
                0x51, // Siena SMU rejects IDs >= 0x51
                0x0047_6400,
            ),
            Self::Genoa => (
                MP1_C2P_MSG_RS,
                MP1_C2P_RESP_RS,
                MP1_C2P_ARG_BASE_SERVER,
                0x60,
                0x0047_6400,
            ),
            Self::Turin => (
                MP1_C2P_MSG_BRH,
                MP1_C2P_RESP_BRH,
                MP1_C2P_ARG_BASE_SERVER,
                0x60,
                0x0058_3200,
            ),
        }
    }
}

/// PSP fTPM / TEE mailbox command trigger (`MP0_C2PMSG_7`).
const MP0_FTPM_CMD: u32 = 0x0381_051c;

/// PSP / MP0 C2P mailbox command/status register (`MP0_C2PMSG_28`, Phoenix/Genoa/Siena).
const MP0_C2P_CMD: u32 = 0x0381_0570;
/// PSP / MP0 C2P mailbox buffer address low (`MP0_C2PMSG_29`).
const MP0_C2P_BUF_LO: u32 = 0x0381_0574;
/// PSP / MP0 C2P mailbox buffer address high (`MP0_C2PMSG_30`).
const MP0_C2P_BUF_HI: u32 = 0x0381_0578;
/// PSP / MP0 RAS/EINJ mailbox (`MP0_C2PMSG_31`).
const MP0_C2P_RAS: u32 = 0x0381_057c;

/// Turin (BRH) PSP / MP0 C2P mailbox registers (`MP0_C2PMSG_28..31` in second C2P block).
const MP0_C2P_CMD_BRH: u32 = 0x0381_0970;
const MP0_C2P_BUF_LO_BRH: u32 = 0x0381_0974;
const MP0_C2P_BUF_HI_BRH: u32 = 0x0381_0978;
const MP0_C2P_RAS_BRH: u32 = 0x0381_097c;

/// PSP / MP0 C2P ready bit.
pub const C2P_READY: u32 = 1 << 31;

/// Phoenix MP1 (SMU v13 client) BIOS mailbox registers (`openSIL SmuPhx`).
const MP1_C2P_MSG: u32 = 0x03b1_0528;
const MP1_C2P_RESP: u32 = 0x03b1_0578;
const MP1_C2P_ARG_BASE: u32 = 0x03b1_0998;
/// Genoa / Siena MP1 (SMU v13 server / RS) BIOS mailbox registers.
const MP1_C2P_MSG_RS: u32 = 0x03b1_0530;
const MP1_C2P_RESP_RS: u32 = 0x03b1_057c;
const MP1_C2P_ARG_BASE_SERVER: u32 = 0x03b1_09c4;
/// Turin MP1 (SMU BRH) BIOS mailbox registers.
const MP1_C2P_MSG_BRH: u32 = 0x03b1_0930;
const MP1_C2P_RESP_BRH: u32 = 0x03b1_097c;

/// SMU v13 response codes.
const SMU_RESP_OK: u32 = 1;
const SMU_RESP_UNKNOWN_CMD: u32 = 0xfe;
/// First invalid BIOS message ID on Phoenix (`SMC_Message_Count_PHX`).
const SMU_PHX_MSG_COUNT: u32 = 0x69;
/// Synthetic Phoenix SMU firmware version (`76.71.0`).
const SMU_PHX_VERSION: u32 = 0x004c_4700;

/// Phoenix / Genoa / Siena MPIO C2P mailbox command/status, arguments, and doorbell registers.
const MPIO_C2P_CMD: u32 = 0x0c91_09c8;
/// MPIO argument registers (`0x0c91_09cc + 4 * n`, n = 0..6).
const MPIO_ARG: u32 = 0x0c91_09cc;
const MPIO_C2P_DOORBELL: u32 = 0x0c91_0554;
/// Turin (BRH) MPIO C2P doorbell register.
const MPIO_C2P_DOORBELL_BRH: u32 = 0x0c91_0954;
const MPIO_READY_OK: u32 = 0x8000_0001;

/// SMU thread enable / topology configuration registers (Zen 4 CCX/SMU).
const SMU_THREAD_ENABLE: u32 = 0x0005_a818;
const SMU_THREAD_CONFIG: u32 = 0x0005_a81c;

/// NBIO IOAPIC ID register (`IOHUB0NBIO0::IOAPIC_ID_REGISTER`).
const NBIO_IOAPIC_ID_REG: u32 = 0x0280_1000;
/// IOHC programmable bridge device remap table (`0x13b1_00b8 + 4 * bridge`, 20 entries).
const IOHC_DEV_REMAP_BASE: u32 = 0x13b1_00b8;
/// NBIO IOAPIC bridge interrupt routing table (`0x1430_0040 + 4 * bridge`, 20 entries).
const NBIO_BR_INT_ROUTING_BASE: u32 = 0x1430_0040;
const NBIO_MAX_BRIDGES: u32 = 20;
/// NBIO PSP BAR low/high SMN addresses (`NBIFMM::PSP_BASE_ADDR_LO/HI`).
pub const NBIO_PSP_BAR_LO: u32 = 0x13b1_02e0;
pub const NBIO_PSP_BAR_HI: u32 = 0x13b1_02e4;
const NBIO_IOAPIC_BAR_LO: u32 = 0x13b1_02f0;

/// Primary IOMMU (`00:00.2`) PCI capability registers aliased in SMN (`IOMMU::L2`, PPR 55570).
pub const IOMMU_CAP_SMN_BASE: u32 = 0x13f0_0000;
const IOMMU_CAP_HEADER: u32 = IOMMU_CAP_SMN_BASE + 0x40;
const IOMMU_CAP_BAR_LO: u32 = IOMMU_CAP_SMN_BASE + 0x44;
const IOMMU_CAP_BAR_HI: u32 = IOMMU_CAP_SMN_BASE + 0x48;
const IOMMU_CAP_RANGE: u32 = IOMMU_CAP_SMN_BASE + 0x4c;
const IOMMU_CAP_MISC: u32 = IOMMU_CAP_SMN_BASE + 0x50;
/// Default `IOMMU_CAP_HEADER` (`D00F2x040`): CapID=0x0f, CapType=3, CapRev=1, EFRSup=1.
pub const IOMMU_CAP_HEADER_DEFAULT: u32 = 0x080b_000f;
/// Default `IOMMU_CAP_MISC` (`D00F2x050`, PPR 55570): GVA_SIZE=0x2 (48-bit),
/// PA_SIZE=0x30 (48-bit), VA_SIZE=0x40 (64-bit).
pub const IOMMU_CAP_MISC_DEFAULT: u32 = 0x0020_3040;

/// A GET_ASK the chipset completes against RAM: the ASKs at `buffer`, the
/// SETUP_LINK `phase` they come back from.
#[derive(Debug, Clone, Copy)]
pub struct MpioGetAsk {
    pub buffer: u64,
    pub count: u32,
    pub phase: u32,
}

/// A TRANSFER_ASK the chipset inspects in RAM to trace the submitted ASK table.
#[derive(Debug, Clone, Copy)]
pub struct MpioTransferAsk {
    pub buffer: u64,
    pub count: u32,
}

/// Human-readable name for an AMD SMU BIOS mailbox message ID.
pub fn smu_msg_name(msg: u32) -> &'static str {
    smu_msg_name_for(AmdSoc::Phoenix, msg)
}

/// Human-readable name for a SoC-specific SMU BIOS mailbox message ID.
pub fn smu_msg_name_for(soc: AmdSoc, msg: u32) -> &'static str {
    match soc {
        AmdSoc::Phoenix => match msg {
            0x01 => "TestMessage",
            0x02 => "GetSmuVersion",
            0x03 => "GetBiosIfVersion",
            0x04 => "GetName",
            0x05 => "EnableSmuFeatures",
            0x0d => "SetBiosDramAddr",
            0x0e => "SetToolsDramAddr",
            0x10 => "TransferTableDramToSmu",
            0x2b => "UsbInit",
            0x2c => "UsbConfigUpdate",
            0x4e => "PowerGateMmHub",
            0x53 => "SetS2dAddr",
            0x54 => "SetS0i3PmeTurnOffDelay",
            _ => "Unknown",
        },
        AmdSoc::Siena | AmdSoc::Genoa | AmdSoc::Turin => match msg {
            0x01 => "TestMessage",
            0x02 => "GetSmuVersion",
            0x03 => "EnableSmuFeatures",
            0x04 => "DisableSmuFeatures",
            // openSIL SmuDefs.h (RS) and SmuInitBrh.c (Turin). Leave
            // reserved IDs unnamed rather than borrowing client opcodes.
            0x05 => "SetBiosDramAddr",
            0x06 => "SetToolsDramAddr",
            0x0a => "UsbInit",
            0x0d => "GetNameString",
            0x10 => "TransferBiosIfTableToSmu",
            0x13 => "UsbConfigUpdate",
            // Songshan and Kunlun both pass the FCH reset policy in arg0.
            0x3b => "SetResetCpuOnSyncFlood",
            0x41 if soc == AmdSoc::Turin => "EnableHsmpInterrupts",
            0x42 => "SetSyncFloodToApml",
            _ if soc != AmdSoc::Turin => match msg {
                0x07 => "SetDebugDramAddr",
                0x08 => "DxioTestMessage",
                0x09 => "ReadCoreCacWeightRegister",
                0x0b => "SleepEntry",
                0x0c => "DcBtc",
                0x0e => "GetClusterOnDieMode",
                0x0f => "GetPerSrcBistPF",
                0x12 => "TransferPcieHotPlugConfigTableToSmu",
                0x14 => "UsbS3Entry",
                0x15 => "UsbS3Exit",
                0x16 => "SetCPPCTableAddr",
                0x17 => "GetCPPCSupportedRegisters",
                0x37 => "FllBootTimeCalibration",
                0x39 => "GetCPPCNominalFrequency",
                0x3a => "GetCPPCLowestFrequency",
                _ => "Unknown",
            },
            _ => "Unknown",
        },
    }
}

/// Human-readable name for an AMD BIOS-to-PSP C2P mailbox command ID.
pub fn psp_cmd_name(cmd: u8) -> &'static str {
    match cmd {
        0x01 => "DRAM_INFO",
        0x02 => "SMM_INFO",
        0x03 => "SX_INFO",
        0x04 => "RSM_INFO",
        0x05 => "FTPM_QUERY",
        0x06 => "BOOT_DONE",
        0x07 => "CLEAR_S3_STS",
        0x08 => "S3_DATA_INFO",
        0x09 => "NOP",
        0x14 => "HSTI_QUERY",
        0x19 => "SET_RPMC_ADDRESS",
        0x1b => "LOCK_DF_REG",
        0x1c => "CLR_S3_STS_ALT",
        0x22 => "SET_PSP_RPMM",
        0x25 => "SEND_BOOT_CONFIG",
        0x27 => "PSP_CAPS_QUERY",
        0x28 => "BOOT_TIME_SVC",
        0x29 => "GET_VERSION",
        0x2f => "LATE_SPL_FUSE",
        0x33 => "ROM_ARMOR1_ENFORCE",
        0x36 => "GET_BOOTPARTITION",
        0x37 => "SET_BOOTPARTITION",
        0x38 => "GET_HSTI_STATE",
        0x40 => "SET_SPL_FUSE",
        0x41 => "RAS_EINJ",
        0x44 => "GET_APOB_INFO",
        0x4a => "PSB_DISABLE",
        0x50 => "ARMOR_ENTER_SMM_MODE",
        0x51 => "ARMOR_SPI_TRANSACTION",
        0x52 => "ARMOR_SWITCH_CS_MODE",
        0x53 => "ARMOR_ENFORCE_LOCK",
        0x62 => "DISABLE_DRTM_CAPABILITY",
        0x6c => "SMM_LOCK",
        _ => "UNKNOWN",
    }
}

/// Human-readable name for an AMD MPIO mailbox command ID.
pub fn mpio_cmd_name(cmd: u32) -> &'static str {
    match cmd {
        // openSIL MpioInitLib.h, FW3 message list.
        0x00 => "GET_FIRMWARE_VERSION",
        0x01 => "GET_STATUS",
        0x02 => "SET_GLOBAL_CONFIG",
        0x03 => "GET_ASK",
        0x04 => "SETUP_LINK",
        0x05 => "ENABLE_CG",
        0x06 => "RECOVER_ASK",
        0x07 => "TRANSFER_ASK",
        0x08 => "TRANSFER_EXT_ATTR",
        0x09 => "PCIE_SPEED_CHANGE",
        0x0a => "PCIE_INITIALIZE_ESM",
        0x0b => "PCIE_RESET_CONTROLLER",
        0x0c => "PCIE_WRITE_STRAP",
        0x0d => "CXL_INITIALIZE",
        0x0e => "GET_DELI_INFO",
        0x10 => "I2C_ENUMERATE",
        0x11 => "I2C_DEVICE",
        0x13 => "HOTPLUG_CONFIG_TABLE_SET",
        0x14 => "HOTPLUG_ENABLE",
        0x15 => "HOTPLUG_DISABLE",
        0x16 => "HOTPLUG_I2C_SWITCH_ADDR_SET",
        0x22 => "UPDATE_LINK",
        0x26 => "PCIE_PROXY_WRITE",
        0x2a => "UBM_PERST_RELEASE",
        0x2c => "CNLI_INITIALIZE",
        _ => "Unknown",
    }
}

/// Human-readable name for an MPIO `SETUP_LINK` phase argument.
pub fn mpio_phase_name(phase: u32) -> &'static str {
    match phase {
        1 => "Map",
        6 => "Configure",
        8 => "Perst",
        0x30 => "Train",
        _ => "Other",
    }
}

/// Host fingerprint SPI, distinct from the host's BIOS SPI100 controller.
pub(crate) const HFP_SPI: u32 = 0x02dc_7000;
const HFP_ROM_ENABLES: u32 = 0x00c0_0000; // SPICntrl0[23:22], clear only

/// A table whose layout we cannot decode is not evidence that firmware
/// omitted it or set the wrong pin functions.
#[derive(Default)]
pub(crate) enum PowerTable {
    #[default]
    Missing,
    Unmodelled,
    Loaded {
        resume_mux: [u8; 2],
    },
}

/// State retained by Phoenix power firmware, not the live mailbox arguments.
#[derive(Default)]
pub(crate) struct PhoenixPower {
    features: u64,
    bios_dram: u64,
    pub pending_table: Option<u64>,
    pub table: PowerTable,
    pub mmhub_save: bool,
    pub tools_dram: Option<u64>,
    pub trace_dram: Option<(u64, u32)>,
}

impl PhoenixPower {
    pub fn s0i3_enabled(&self) -> bool {
        self.features & (1 << 40) != 0
    }
}

/// MPIO identifies each trained link by its first physical lane. The
/// resume policy applies to that link, not to the next vacant PCI function.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Retrain {
    Firmware,
    Os,
}

/// State of the SMN register fabric for one die.
pub struct Smn {
    soc: AmdSoc,
    regs: BTreeMap<u32, u32>,
    pub(crate) power: PhoenixPower,
    assumptions: crate::Assumptions,
    /// Shared SPI flash backing the 64 MiB SMN ROM window (`0x4400_0000..0x4800_0000`).
    flash: NorFlash,
    /// PSP C2P mailbox command/status register.
    pub psp_cmd: u32,
    pub psp_buf_lo: u32,
    pub psp_buf_hi: u32,
    /// Pending PSP C2P command that requires DRAM/flash access in `Phoenix::tick`.
    pub pending_psp_cmd: Option<(u8, u64)>,
    /// SMU MP1 mailbox response registers (client `0x03b1_0578`, RS `0x03b1_057c`, BRH `0x03b1_097c`).
    pub smu_resp: u32,
    pub smu_resp_alt: u32,
    pub smu_resp_brh: u32,
    /// MPIO C2P mailbox response register.
    pub mpio_resp: u32,
    /// What the MPIO firmware model keeps between requests: the ASK count
    /// of the last TRANSFER_ASK and the phase of the last SETUP_LINK.
    mpio_asks: u32,
    mpio_phase: u32,
    pub(crate) mpio_links: BTreeMap<u16, (femu_pci::Bdf, Retrain)>,
    /// Firmware-programmed strap values by (core instance, strap index).
    /// PCI capability exposure is not yet derived from these values.
    mpio_straps: BTreeMap<(u16, u16), u32>,
    /// A TRANSFER_ASK waiting for the chipset to inspect and trace the ASK buffer.
    mpio_transfer_ask: Option<MpioTransferAsk>,
    /// A GET_ASK waiting for [`Smn::take_mpio_get_ask`]: the ASK buffer.
    mpio_get_ask: Option<u64>,
    /// Pending write to `IOAPIC_ID_REGISTER` (`0x0280_1000`) to sync into `nbio_ioapic`.
    pending_nbio_ioapic_id: Option<u32>,
    /// Number of logical cores present on this socket (for clamping `THREAD_ENABLE`).
    cores: usize,
    /// True when this SMN belongs to a peer socket (no BSP, no primary EINJ/SPI).
    is_peer: bool,
    /// Bitmask of enabled threads in `SMU::THREAD_ENABLE` (`0x0005_a818`), bit 0 = BSP.
    thread_enable: u32,
    /// Newly enabled AP thread bits waiting to be released by `Machine`.
    pending_released_cores: u32,
    /// Decoded mailbox / doorbell events queued for `Chipset::take_trace_events`.
    trace_events: Vec<String>,
}

impl Smn {
    pub fn new(flash: NorFlash) -> Self {
        Self::with_soc(flash, 1, AmdSoc::Phoenix)
    }

    pub fn with_cores(flash: NorFlash, cores: usize) -> Self {
        Self::with_soc(flash, cores, AmdSoc::Phoenix)
    }

    pub fn with_soc(flash: NorFlash, cores: usize, soc: AmdSoc) -> Self {
        let mut regs = BTreeMap::new();
        if soc == AmdSoc::Phoenix {
            regs.insert(HFP_SPI, HFP_ROM_ENABLES);
        }
        // MP0_C2PMSG_37 / PSP feature flags: report normal boot (not recovery).
        regs.insert(0x0381_0594, 0);
        regs.insert(0x0381_0994, 0);
        // RS (Siena/Genoa) SMU fuse: CCD_PRESENT[9:0] = SMN[0x5d3b8] >> 22 (bit 22 = CCD 0),
        // CCD_PRESENT[11:10] = SMN[0x5d3bc] & 3, CCD_DISABLE = SMN[0x5d3bc] >> 2.
        if matches!(soc, AmdSoc::Siena | AmdSoc::Genoa) {
            regs.insert(0x0005_d3b8, 1 << 22);
            regs.insert(0x0005_d3bc, 0x0000_0000);
        }
        // SMU::THREAD_CONFIG (0x0005_a81c):
        //   bits 3:0 = cores_per_complex - 1, bits 7:4 = complexes - 1 (0), bit 8 = NOT_SMT (1).
        let core_count = (cores.clamp(1, 8) - 1) as u32;
        regs.insert(SMU_THREAD_CONFIG, core_count | (1 << 8));
        // Default NBIO bridge interrupt routing for Internal Bus A (`00:08.1`, devfn 0x41,
        // bridge index 16): group 3, swizzle 2 (`0x0000_0023`), matching K11 hardware
        // (INTD# -> NBIO pin 13, INTA# -> NBIO pin 14).
        regs.insert(IOHC_DEV_REMAP_BASE + 16 * 4, (8 << 3) | 1);
        regs.insert(NBIO_BR_INT_ROUTING_BASE + 16 * 4, 0x0000_0023);
        // Primary IOMMU capability block (D00F2x040..050 aliased at SMN 0x13f0_0040..050).
        regs.insert(IOMMU_CAP_HEADER, IOMMU_CAP_HEADER_DEFAULT);
        regs.insert(IOMMU_CAP_RANGE, 0);
        regs.insert(IOMMU_CAP_MISC, IOMMU_CAP_MISC_DEFAULT);
        Self {
            soc,
            regs,
            power: PhoenixPower::default(),
            assumptions: crate::Assumptions::default(),
            flash,
            psp_cmd: C2P_READY,
            psp_buf_lo: 0,
            psp_buf_hi: 0,
            pending_psp_cmd: None,
            smu_resp: SMU_RESP_OK,
            smu_resp_alt: SMU_RESP_OK,
            smu_resp_brh: SMU_RESP_OK,
            mpio_resp: MPIO_READY_OK,
            mpio_asks: 0,
            mpio_phase: 0,
            mpio_links: BTreeMap::new(),
            mpio_straps: BTreeMap::new(),
            mpio_transfer_ask: None,
            mpio_get_ask: None,
            pending_nbio_ioapic_id: None,
            cores,
            is_peer: false,
            thread_enable: 1,
            pending_released_cores: 0,
            trace_events: Vec::new(),
        }
    }

    /// Marks this SMN instance as a peer socket (no BSP running yet, so
    /// `THREAD_ENABLE` starts cleared instead of having bit 0 pre-enabled).
    pub fn set_peer_socket(&mut self) {
        self.is_peer = true;
        self.thread_enable = 0;
    }

    pub fn soc(&self) -> AmdSoc {
        self.soc
    }

    pub fn push_trace(&mut self, event: String) {
        self.trace_events.push(event);
    }

    pub fn take_trace_events(&mut self) -> Vec<String> {
        std::mem::take(&mut self.trace_events)
    }

    pub(crate) fn unmodelled_table(&mut self, field: &'static str) {
        self.assumptions.record(field, 0x10);
    }

    pub(crate) fn report_gaps(&self, audit: &mut femu_pc::Audit) {
        self.assumptions.report(audit);
    }

    /// Phoenix PSP BootDone checks both ROM enables and the ROM chip
    /// select. The two client boards boot from CS0; CS2 is not mandatory.
    pub(crate) fn hfp_reaches_rom(&self) -> bool {
        let control = self.regs.get(&HFP_SPI).copied().unwrap_or_default();
        let alt_cs = self
            .regs
            .get(&(HFP_SPI + 0x1c))
            .copied()
            .unwrap_or_default()
            >> 8;
        control & HFP_ROM_ENABLES != 0 || alt_cs & 3 == 0
    }

    fn smu_args_at(&self, arg_base: u32) -> [u32; 6] {
        std::array::from_fn(|i| {
            self.regs
                .get(&(arg_base + (i as u32) * 4))
                .copied()
                .unwrap_or(0)
        })
    }

    fn set_smu_arg_at(&mut self, arg_base: u32, index: u32, value: u32) {
        self.regs.insert(arg_base + index * 4, value);
    }

    fn mpio_args(&self) -> [u32; 6] {
        std::array::from_fn(|i| {
            self.regs
                .get(&(MPIO_ARG + (i as u32) * 4))
                .copied()
                .unwrap_or(0)
        })
    }

    fn handle_smu_msg(&mut self, msg: u32, channel: u8) {
        // channel: 0 = Phoenix primary (0x03b1_0528), 1 = RS/server (0x03b1_0530), 2 = BRH/Turin (0x03b1_0930)
        let (_, _, _, msg_limit, version) = self.soc.smu_mailbox();
        let arg_base = match channel {
            0 => MP1_C2P_ARG_BASE,
            1 => {
                if self.soc == AmdSoc::Phoenix {
                    MP1_C2P_ARG_BASE
                } else {
                    MP1_C2P_ARG_BASE_SERVER
                }
            }
            _ => MP1_C2P_ARG_BASE_SERVER,
        };
        let prev_resp = match channel {
            0 => self.smu_resp,
            1 => self.smu_resp_alt,
            _ => self.smu_resp_brh,
        };
        let args = self.smu_args_at(arg_base);
        let enforce_limit = matches!(
            (self.soc, channel),
            (AmdSoc::Phoenix, 0) | (AmdSoc::Siena | AmdSoc::Genoa, 1) | (AmdSoc::Turin, 2)
        );
        let (resp, out0) = if enforce_limit && msg >= msg_limit {
            (SMU_RESP_UNKNOWN_CMD, args[0])
        } else {
            match msg {
                0x01 => {
                    // TestMessage: real SMU increments arg0 by 1.
                    let next = args[0].wrapping_add(1);
                    self.set_smu_arg_at(arg_base, 0, next);
                    (SMU_RESP_OK, next)
                }
                0x02 => {
                    // GetSmuVersion: return synthetic SMU version in arg0.
                    self.set_smu_arg_at(arg_base, 0, version);
                    (SMU_RESP_OK, version)
                }
                0x0d if enforce_limit && self.soc != AmdSoc::Phoenix => {
                    let brand = crate::phoenix::epyc_brand(self.soc);
                    match brand.as_flattened().get(args[0] as usize) {
                        Some(&word) => {
                            self.set_smu_arg_at(arg_base, 0, word);
                            (SMU_RESP_OK, word)
                        }
                        None => (SMU_RESP_UNKNOWN_CMD, args[0]),
                    }
                }
                _ if self.soc == AmdSoc::Phoenix && channel == 0 => {
                    let pair = u64::from(args[0]) | (u64::from(args[1]) << 32);
                    match msg {
                        // Feature requests are additive. A later request for
                        // another feature must not turn S0i3 back off.
                        0x05 => self.power.features |= pair,
                        0x0d => self.power.bios_dram = pair,
                        0x0e => self.power.tools_dram = Some(pair),
                        0x53 => self.power.trace_dram = Some((pair, args[2])),
                        // Table 3 is GPIO data, not another power table.
                        0x10 if args[0] == 0 => {
                            self.power.pending_table = Some(self.power.bios_dram);
                            self.smu_resp = 0;
                            self.push_trace(format!(
                                "SMU msg=0x10(TransferTableDramToSmu) table=PP addr={:#x} pending",
                                self.power.bios_dram
                            ));
                            return;
                        }
                        0x4e => self.power.mmhub_save = true,
                        _ => self.assumptions.record("SMU", msg),
                    }
                    (SMU_RESP_OK, args[0])
                }
                _ => (SMU_RESP_OK, args[0]),
            }
        };
        match channel {
            0 => self.smu_resp = resp,
            1 => self.smu_resp_alt = resp,
            _ => self.smu_resp_brh = resp,
        }
        let warn = if prev_resp != 0 {
            " [warn: resp not cleared]"
        } else {
            ""
        };
        let chan = match (self.soc, channel) {
            (AmdSoc::Phoenix, 0) => "SMU",
            (AmdSoc::Phoenix, 1) => "SMU(alt)",
            (_, 1) => "SMU(RS)",
            (_, 2) => "SMU(BRH)",
            _ => "SMU",
        };
        let name = smu_msg_name_for(self.soc, msg);
        self.trace_events.push(format!(
            "{chan} msg={msg:#04x}({name}) args=[{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}] => resp={resp:#x} arg0={out0:#x}{warn}",
            args[0], args[1], args[2], args[3], args[4], args[5]
        ));
    }
}

impl Default for Smn {
    fn default() -> Self {
        Self::new(NorFlash::from_bytes(
            Vec::new(),
            femu_spi::NorFlashConfig::w25q128jv(),
        ))
    }
}

impl Smn {
    pub fn read(&mut self, addr: u32) -> u32 {
        let aligned = addr & !3;
        // 64 MiB SMN SPI ROM window (0x4400_0000..0x4800_0000), wrapping at flash size.
        if (0x4400_0000..0x4800_0000).contains(&aligned) {
            let len = self.flash.len();
            if len != 0 {
                let off = ((aligned - 0x4400_0000) as usize) % len;
                if off + 4 <= len {
                    let mut buf = [0u8; 4];
                    self.flash.read_raw(off as u32, &mut buf);
                    return u32::from_le_bytes(buf);
                }
                return 0xffff_ffff;
            }
        }
        match aligned {
            MP0_C2P_CMD | MP0_C2P_CMD_BRH => self.psp_cmd,
            MP0_C2P_BUF_LO | MP0_C2P_BUF_LO_BRH => self.psp_buf_lo,
            MP0_C2P_BUF_HI | MP0_C2P_BUF_HI_BRH => self.psp_buf_hi,
            MP0_C2P_RAS | MP0_C2P_RAS_BRH => self.regs.get(&aligned).copied().unwrap_or(C2P_READY),
            MP1_C2P_RESP => self.smu_resp,
            MP1_C2P_RESP_RS => self.smu_resp_alt,
            MP1_C2P_RESP_BRH => self.smu_resp_brh,
            MPIO_C2P_CMD => self.mpio_resp,
            addr if addr == self.soc.thread_enable() => self.thread_enable,
            _ => self.regs.get(&aligned).copied().unwrap_or(0),
        }
    }

    pub fn write(&mut self, addr: u32, value: u32) {
        let aligned = addr & !3;
        match aligned {
            HFP_SPI if self.soc == AmdSoc::Phoenix => {
                let writable = self.regs[&HFP_SPI] | !HFP_ROM_ENABLES;
                self.regs.insert(aligned, value & writable);
            }
            MP0_FTPM_CMD => {
                if value != 0 {
                    self.trace_events
                        .push(format!("PSP fTPM/TEE cmd={value:#x}"));
                }
                self.regs.insert(aligned, 0);
            }
            MP0_C2P_CMD | MP0_C2P_CMD_BRH => {
                let cmd = ((value >> 16) & 0xff) as u8;
                let buf = u64::from(self.psp_buf_lo) | (u64::from(self.psp_buf_hi) << 32);
                if cmd != 0 {
                    // Defer all non-zero PSP C2P commands to Phoenix::tick so DRAM buffers
                    // can be validated, handled semantically, and logged.
                    self.pending_psp_cmd = Some((cmd, buf));
                    self.psp_cmd = value & !C2P_READY;
                } else {
                    self.psp_cmd = C2P_READY;
                }
            }
            MP0_C2P_BUF_LO | MP0_C2P_BUF_LO_BRH => self.psp_buf_lo = value,
            MP0_C2P_BUF_HI | MP0_C2P_BUF_HI_BRH => self.psp_buf_hi = value,
            MP0_C2P_RAS | MP0_C2P_RAS_BRH => {
                const EINJ_BUF_BASE: u64 = 0x76ff_0000;
                const MBOX_STATUS_UNSUPPORTED: u32 = 0x11 << 24;
                let cmd = (value >> 16) & 0xf;
                let reply = if !self.is_peer && self.soc == AmdSoc::Turin {
                    let reply_data = if cmd < 4 {
                        ((EINJ_BUF_BASE >> (cmd * 16)) & 0xffff) as u32
                    } else {
                        0
                    };
                    C2P_READY | reply_data
                } else {
                    C2P_READY | MBOX_STATUS_UNSUPPORTED
                };
                self.trace_events
                    .push(format!("PSP RAS/EINJ mailbox write={value:#x}"));
                self.regs.insert(aligned, reply);
            }
            // AMD FCH SATA AHCI Enclosure Management Control (`EM_CTL` at 0x03x0_1020):
            // bit 8 (TM, Transmit Message) is self-clearing once the SGPIO frame is sent.
            a if (a & 0xff0f_ffff) == 0x0300_1020 => {
                self.regs.insert(aligned, value & !(1 << 8));
            }
            MP1_C2P_MSG => {
                self.regs.insert(aligned, value);
                self.handle_smu_msg(value, 0);
            }
            MP1_C2P_RESP => self.smu_resp = value,
            MP1_C2P_MSG_RS => {
                self.regs.insert(aligned, value);
                self.handle_smu_msg(value, 1);
            }
            MP1_C2P_RESP_RS => self.smu_resp_alt = value,
            MP1_C2P_MSG_BRH => {
                self.regs.insert(aligned, value);
                self.handle_smu_msg(value, 2);
            }
            MP1_C2P_RESP_BRH => self.smu_resp_brh = value,
            MPIO_C2P_CMD => {
                let cmd = (value >> 8) & 0xff;
                let args = self.mpio_args();
                let name = match (self.soc, cmd) {
                    (AmdSoc::Phoenix, 0x24) => "S0I3_LINK_POLICY",
                    (AmdSoc::Phoenix, 0x25) => "PCIE_S0I3_EP",
                    _ => mpio_cmd_name(cmd),
                };
                match cmd {
                    // TRANSFER_ASK: buffer in arg0(hi)/arg1(lo), type in arg2, ASK count in arg4.
                    0x07 => {
                        let buffer = u64::from(args[1]) | (u64::from(args[0]) << 32);
                        let count = args[4];
                        self.mpio_asks = count;
                        self.mpio_transfer_ask = Some(MpioTransferAsk { buffer, count });
                        self.trace_events.push(format!(
                            "MPIO cmd={cmd:#04x}({name}) buf={buffer:#x} type={:#x} count={count}",
                            args[2]
                        ));
                    }
                    // SETUP_LINK: phase in arg0.
                    0x04 => {
                        self.mpio_phase = args[0];
                        let phase_name = mpio_phase_name(args[0]);
                        self.trace_events.push(format!(
                            "MPIO cmd={cmd:#04x}({name}) phase={:#x}({phase_name}) args=[{:#x}, {:#x}, {:#x}]",
                            args[0], args[1], args[2], args[3]
                        ));
                    }
                    // GET_ASK: buffer in arg1, filled by the chipset in tick().
                    0x03 => {
                        let buffer = u64::from(args[1]);
                        self.mpio_get_ask = Some(buffer);
                        self.trace_events.push(format!(
                            "MPIO cmd={cmd:#04x}({name}) buf={buffer:#x} count={} phase={:#x}({})",
                            self.mpio_asks,
                            self.mpio_phase,
                            mpio_phase_name(self.mpio_phase)
                        ));
                    }
                    0x0c => {
                        let core = (args[0] >> 16) as u16;
                        let index = args[0] as u16;
                        self.mpio_straps.insert((core, index), args[1]);
                        self.trace_events.push(format!(
                            "MPIO cmd={cmd:#04x}({name}) args=[{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}] core={core} index={index:#x} phase={:#x}",
                            args[0], args[1], args[2], args[3], args[4], args[5], self.mpio_phase
                        ));
                    }
                    // I2C_DEVICE (UBM DFC query): report 0 DFCs for the requested HFC index.
                    0x11 => {
                        let hfc = args[0] & 0xff;
                        self.regs.insert(MPIO_ARG + 4, hfc);
                        self.trace_events.push(format!(
                            "MPIO cmd={cmd:#04x}({name}) hfc={hfc} dfc={} => count=0",
                            args[1]
                        ));
                    }
                    // PCIE_PROXY (0x26): SMN read (mask==0) or RMW write (mask!=0) on behalf of host.
                    0x26 => {
                        let target = args[0];
                        let mask = args[1];
                        let val = args[2];
                        let cur = self.read(target);
                        if mask == 0 {
                            self.regs.insert(MPIO_ARG, cur);
                        } else {
                            let next = (cur & !mask) | (val & mask);
                            self.write(target, next);
                            self.regs.insert(MPIO_ARG, next);
                        }
                        self.trace_events.push(format!(
                            "MPIO cmd={cmd:#04x}({name}) addr={target:#x} mask={mask:#x} val={val:#x}"
                        ));
                    }
                    _ => {
                        if self.soc == AmdSoc::Phoenix {
                            if let (0x24, 3, Ok(lane)) = (cmd, args[1], u16::try_from(args[0]))
                                && let Some((_, policy)) = self.mpio_links.get_mut(&lane)
                            {
                                *policy = Retrain::Os;
                            } else {
                                self.assumptions.record("MPIO", cmd);
                            }
                        }
                        self.trace_events.push(format!(
                            "MPIO cmd={cmd:#04x}({name}) args=[{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}]",
                            args[0], args[1], args[2], args[3], args[4], args[5]
                        ));
                    }
                }
                self.mpio_resp = if self.mpio_get_ask.is_some() {
                    0
                } else {
                    MPIO_READY_OK
                };
                // MPIO cmd 0x07 returns status=1 in arg0 (0x0c91_09cc).
                if cmd == 0x07 {
                    self.regs.insert(MPIO_ARG, 1);
                }
                self.regs.insert(aligned, value);
            }
            MPIO_C2P_DOORBELL | MPIO_C2P_DOORBELL_BRH => {
                if self.mpio_get_ask.is_none() {
                    self.mpio_resp = MPIO_READY_OK;
                }
            }
            addr if addr == self.soc.thread_enable() => {
                // Clamp to the node's present core mask so out-of-range bits cannot
                // alias into another socket's CPU range.
                let present_mask =
                    (1u64.wrapping_shl(self.cores.min(32) as u32)).wrapping_sub(1) as u32;
                let enabled = if self.soc == AmdSoc::Phoenix {
                    value & 0xffff & present_mask
                } else {
                    value & present_mask
                };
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
            _ => {
                self.regs.insert(aligned, value);
            }
        }
    }

    /// Consumes a pending `TRANSFER_ASK` so the chipset can trace the ASK buffer in RAM.
    pub fn take_mpio_transfer_ask(&mut self) -> Option<MpioTransferAsk> {
        self.mpio_transfer_ask.take()
    }

    /// The GET_ASK MPIO is busy with, for the chipset to complete against
    /// RAM; [`Smn::mpio_done`] then reports it.
    pub fn take_mpio_get_ask(&mut self) -> Option<MpioGetAsk> {
        let buffer = self.mpio_get_ask.take()?;
        Some(MpioGetAsk {
            buffer,
            count: self.mpio_asks,
            phase: self.mpio_phase,
        })
    }

    /// MPIO finished its request.
    pub fn mpio_done(&mut self) {
        self.mpio_resp = MPIO_READY_OK;
    }

    pub fn set(&mut self, addr: u32, value: u32) {
        self.regs.insert(addr & !3, value);
    }

    pub fn complete_psp_cmd(&mut self, status: u16) {
        self.pending_psp_cmd = None;
        self.psp_cmd = C2P_READY | u32::from(status);
    }

    /// Consumes a pending SMN write to `IOAPIC_ID_REGISTER` (`0x0280_1000`).
    pub fn take_nbio_ioapic_id(&mut self) -> Option<u32> {
        self.pending_nbio_ioapic_id.take()
    }

    /// Mirrors an MMIO-written NBIO IOAPIC ID back into SMN `0x0280_1000`
    /// unless a newer SMN write is waiting to be applied.
    pub fn sync_nbio_ioapic_id(&mut self, id: u32) {
        if self.pending_nbio_ioapic_id.is_none() {
            self.regs.insert(NBIO_IOAPIC_ID_REG, id);
        }
    }

    /// Consumes newly enabled AP thread bits from the populated CCD.
    pub fn take_released_cores(&mut self) -> u64 {
        u64::from(std::mem::take(&mut self.pending_released_cores))
    }

    /// The NBIO IOAPIC's base from `IOAPIC_BASE_ADDR_LO`/`HI` (IOHC 2F0h),
    /// if enabled.
    pub fn ioapic_bar_base(&self) -> Option<u64> {
        let lo = self.regs.get(&NBIO_IOAPIC_BAR_LO).copied().unwrap_or(0);
        let hi = self
            .regs
            .get(&(NBIO_IOAPIC_BAR_LO + 4))
            .copied()
            .unwrap_or(0);
        (lo & 1 != 0).then(|| u64::from(hi) << 32 | u64::from(lo & 0xffff_ff00))
    }

    /// Returns `(bar_base, id_reg_val)` for NBIO root bridge `rb` (`0..8`) on multi-RB SoCs.
    pub fn nbio_ioapic_for_rb(&self, rb: u8) -> Option<(u64, u32)> {
        if rb >= 8 {
            return None;
        }
        let bar_lo_addr =
            (if rb < 4 { 0x13b1_02f0 } else { 0x1d41_02f0 }) + u32::from(rb & 3) * 0x10_0000;
        let id_addr =
            (if rb < 4 { 0x0280_1000 } else { 0x1d00_1000 }) + u32::from(rb & 3) * 0x10_0000;
        let lo = self.regs.get(&bar_lo_addr).copied().unwrap_or(0);
        if lo & 1 == 0 {
            return None;
        }
        let hi = self.regs.get(&(bar_lo_addr + 4)).copied().unwrap_or(0);
        let base = u64::from(hi) << 32 | u64::from(lo & 0xffff_ff00);
        let id = self.regs.get(&id_addr).copied().unwrap_or(0);
        Some((base, id))
    }

    /// Resolves the NBIO IOAPIC input pin (`0..24`) for a PCI INTx pin (`0=INTA..3=INTD`)
    /// behind the bridge matching `devfn` (`device << 3 | function`), using the live
    /// IOHC remap (`0x13b1_00b8`) and IOAPIC routing (`0x1430_0040`) SMN tables.
    pub fn nbio_bridge_irq_pin(&self, devfn: u8, intx_pin: u8) -> Option<u8> {
        for idx in 0..NBIO_MAX_BRIDGES {
            let remap = self
                .regs
                .get(&(IOHC_DEV_REMAP_BASE + idx * 4))
                .copied()
                .unwrap_or(0);
            if (remap & 0xff) as u8 == devfn {
                let routing = self
                    .regs
                    .get(&(NBIO_BR_INT_ROUTING_BASE + idx * 4))
                    .copied()
                    .unwrap_or(0);
                let group = (routing & 0x7) as u8;
                let swizzle = ((routing >> 4) & 0x3) as u8;
                return Some(group * 4 + (swizzle + (intx_pin & 3)) % 4);
            }
        }
        None
    }

    /// Returns the enabled 32-bit PSP BAR base address from `NBIO_PSP_BAR_LO`, if enabled.
    pub fn psp_bar_base(&self) -> Option<u64> {
        let lo = self.regs.get(&NBIO_PSP_BAR_LO).copied().unwrap_or(0);
        if lo & 1 != 0 {
            Some(u64::from(lo & 0xfff0_0000))
        } else {
            None
        }
    }

    /// Returns the 512 KiB-aligned primary IOMMU MMIO base from
    /// `SMN 0x13f0_0044`/`0x13f0_0048` (aliased with `00:00.2 0x44`/`0x48`), if enabled.
    pub fn iommu_bar_base(&self) -> Option<u64> {
        let lo = self.regs.get(&IOMMU_CAP_BAR_LO).copied().unwrap_or(0);
        if lo & 1 == 0 {
            return None;
        }
        let hi = self.regs.get(&IOMMU_CAP_BAR_HI).copied().unwrap_or(0);
        let base = (u64::from(hi) << 32) | u64::from(lo & !0x7_ffff);
        (base != 0).then_some(base)
    }
}

impl crate::fabric::SmnNode for Smn {
    fn read(&mut self, addr: u32) -> u32 {
        Smn::read(self, addr)
    }

    fn write(&mut self, addr: u32, value: u32) {
        Smn::write(self, addr, value);
    }

    fn psp_bar(&self) -> Option<(u64, u64)> {
        self.psp_bar_base().map(|base| (base, 0x10_0000))
    }

    fn nbio_ioapic_bar(&self, rb: u8) -> Option<u64> {
        self.nbio_ioapic_for_rb(rb).map(|(base, _)| base)
    }

    fn nbio_ioapic_id(&self, rb: u8) -> Option<u32> {
        self.nbio_ioapic_for_rb(rb).map(|(_, id)| id)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smu_psp_and_mpio_mailboxes_complete_with_semantics_and_trace() {
        let mut smn = Smn::with_soc(
            NorFlash::from_bytes(Vec::new(), femu_spi::NorFlashConfig::w25q128jv()),
            4,
            AmdSoc::Phoenix,
        );

        // SMU TestMessage (0x01): clears resp, writes arg0=0x41, expects arg0=0x42 and resp=OK.
        smn.write(MP1_C2P_RESP, 0);
        smn.write(MP1_C2P_ARG_BASE, 0x41);
        smn.write(MP1_C2P_MSG, 0x01);
        assert_eq!(smn.read(MP1_C2P_RESP), SMU_RESP_OK);
        assert_eq!(smn.read(MP1_C2P_ARG_BASE), 0x42);

        // SMU GetSmuVersion (0x02) without clearing resp flags warning in trace.
        smn.write(MP1_C2P_MSG, 0x02);
        assert_eq!(smn.read(MP1_C2P_RESP), SMU_RESP_OK);
        assert_eq!(smn.read(MP1_C2P_ARG_BASE), SMU_PHX_VERSION);

        // SMU out-of-range message ID (>= 0x69) returns UnknownCmd (0xfe).
        smn.write(MP1_C2P_RESP, 0);
        smn.write(MP1_C2P_MSG, SMU_PHX_MSG_COUNT);
        assert_eq!(smn.read(MP1_C2P_RESP), SMU_RESP_UNKNOWN_CMD);

        // PSP C2P mailbox: non-zero commands are deferred to Phoenix::tick and completed via complete_psp_cmd.
        smn.write(MP0_C2P_BUF_LO, 0x1000);
        smn.write(MP0_C2P_BUF_HI, 0);
        smn.write(MP0_C2P_CMD, 0x001b_0000);
        assert_eq!(smn.pending_psp_cmd, Some((0x1b, 0x1000)));
        assert_eq!(smn.read(MP0_C2P_CMD) & C2P_READY, 0);
        smn.complete_psp_cmd(0);
        let st = smn.read(MP0_C2P_CMD);
        assert_ne!(st & C2P_READY, 0, "PSP C2P ready bit set");
        assert_eq!(st & 0xffff, 0, "PSP C2P status OK");

        // MPIO mailbox: TRANSFER_ASK records count and pending inspection, returns status=1 in arg0.
        smn.write(MPIO_ARG + 4, 0x2000);
        smn.write(MPIO_ARG + 16, 3);
        smn.write(MPIO_C2P_CMD, 0x07 << 8);
        smn.write(MPIO_C2P_DOORBELL, 1);
        assert_eq!(smn.read(MPIO_C2P_CMD), MPIO_READY_OK);
        assert_eq!(smn.read(MPIO_ARG), 1);
        let xfer = smn.take_mpio_transfer_ask().expect("pending transfer_ask");
        assert_eq!(xfer.buffer, 0x2000);
        assert_eq!(xfer.count, 3);

        // SMU::THREAD_ENABLE masks writes to low 16 bits and releases only newly enabled cores.
        smn.write(SMU_THREAD_ENABLE, 0xdead_0007);
        assert_eq!(smn.read(SMU_THREAD_ENABLE), 0x0007);
        assert_eq!(smn.take_released_cores(), 0x0006);
        assert_eq!(smn.take_released_cores(), 0);
    }

    #[test]
    fn server_ap_release_uses_ccd_zero_not_the_phoenix_register() {
        for (soc, addr) in [
            (AmdSoc::Siena, 0x3008_1018),
            (AmdSoc::Genoa, 0x3008_1018),
            (AmdSoc::Turin, 0x203c_0020),
        ] {
            let empty = NorFlash::from_bytes(Vec::new(), femu_spi::NorFlashConfig::w25q128jv());
            let mut smn = Smn::with_soc(empty, 2, soc);
            smn.write(SMU_THREAD_ENABLE, 3);
            assert_eq!(smn.take_released_cores(), 0);
            assert_eq!(smn.read(addr), 1);
            smn.write(addr, 3);
            assert_eq!(smn.take_released_cores(), 2);
            smn.write(addr, 3);
            assert_eq!(smn.take_released_cores(), 0);
        }
    }

    #[test]
    fn siena_and_turin_mailboxes_use_generation_specific_addresses() {
        let empty = NorFlash::from_bytes(Vec::new(), femu_spi::NorFlashConfig::w25q128jv());
        // Siena: SMU RS (0x03b1_0530/057c/09c4) with ID limit 0x51.
        let mut siena = Smn::with_soc(empty.clone(), 1, AmdSoc::Siena);
        siena.write(MP1_C2P_RESP_RS, 0);
        siena.write(MP1_C2P_ARG_BASE_SERVER, 0x10);
        siena.write(MP1_C2P_MSG_RS, 0x01);
        assert_eq!(siena.read(MP1_C2P_RESP_RS), SMU_RESP_OK);
        assert_eq!(siena.read(MP1_C2P_ARG_BASE_SERVER), 0x11);
        siena.write(MP1_C2P_RESP_RS, 0);
        siena.write(MP1_C2P_MSG_RS, 0x51);
        assert_eq!(siena.read(MP1_C2P_RESP_RS), SMU_RESP_UNKNOWN_CMD);

        // Turin: SMU BRH (0x03b1_0930/097c/09c4), PSP BRH (0x0381_0970), MPIO doorbell (0x0c91_0954).
        let mut turin = Smn::with_soc(empty, 1, AmdSoc::Turin);
        turin.write(MP1_C2P_RESP_BRH, 0);
        turin.write(MP1_C2P_MSG_BRH, 0x02);
        assert_eq!(turin.read(MP1_C2P_RESP_BRH), SMU_RESP_OK);
        assert_eq!(turin.read(MP1_C2P_ARG_BASE_SERVER), 0x0058_3200);

        for index in 0..12 {
            turin.write(MP1_C2P_RESP_BRH, 0);
            turin.write(MP1_C2P_ARG_BASE_SERVER, index);
            turin.write(MP1_C2P_MSG_BRH, 0x0d);
            assert_eq!(turin.read(MP1_C2P_RESP_BRH), SMU_RESP_OK);
            assert_eq!(
                turin.read(MP1_C2P_ARG_BASE_SERVER),
                crate::phoenix::epyc_brand(AmdSoc::Turin).as_flattened()[index as usize]
            );
        }

        turin.write(MP0_C2P_BUF_LO_BRH, 0x4000);
        turin.write(MP0_C2P_BUF_HI_BRH, 0);
        turin.write(MP0_C2P_CMD_BRH, 0x0006_0000);
        assert_eq!(turin.pending_psp_cmd, Some((0x06, 0x4000)));
        turin.complete_psp_cmd(0);
        assert_ne!(turin.read(MP0_C2P_CMD_BRH) & C2P_READY, 0);

        // V241 programs both AER capability straps on RB2 before CONFIGURE.
        for selector in [0x20007, 0x200f1] {
            turin.write(MPIO_ARG, selector);
            turin.write(MPIO_ARG + 4, 1);
            turin.write(MPIO_C2P_CMD, 0x0c << 8);
            turin.write(MPIO_C2P_DOORBELL_BRH, 1);
        }
        assert_eq!(turin.mpio_straps.get(&(2, 7)), Some(&1));
        assert_eq!(turin.mpio_straps.get(&(2, 0xf1)), Some(&1));
        turin.write(MPIO_C2P_CMD, 0x01 << 8);
        turin.write(MPIO_C2P_DOORBELL_BRH, 1);
        assert_eq!(turin.read(MPIO_C2P_CMD), MPIO_READY_OK);
    }
}
