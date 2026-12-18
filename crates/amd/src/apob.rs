//! Synthetic AMD PSP Output Block (APOB) builder.
//!
//! ABL populates the APOB in DRAM at BIOS directory entry `0x61`'s destination
//! before releasing x86. PEI modules (`ApobPhxPei`, `ApobRsPei`, `ApobBrhPei`,
//! and fabric/memory PEIMs) read the system memory map, CCX topology, and root
//! bridge order from it.

use crate::smn::AmdSoc;

const APOB_SIGNATURE: &[u8; 4] = b"APOB";
const APOB_VERSION: u32 = 0x0018;
const APOB_HEADER_SIZE: usize = 0x10;
const APOB_ENTRY_HEADER_SIZE: usize = 0x30;

pub const GROUP_MEMORY: u32 = 1;
pub const GROUP_CCX: u32 = 3;
pub const GROUP_GENERAL: u32 = 7;
pub const GROUP_SMBIOS: u32 = 8;
pub const GROUP_FABRIC: u32 = 9;
pub const GROUP_APCB: u32 = 10;

pub const TYPE_SYS_MEM_MAP: u32 = 9;
pub const TYPE_SYS_NPS_INFO: u32 = 0x13;
pub const TYPE_SYS_CXL_INFO: u32 = 0x14;
pub const TYPE_SYS_CXL_INFO_V2: u32 = 0x18;
pub const TYPE_SYS_RB_ORDER_INFO: u32 = 0x2c;
pub const TYPE_APCB_UPDATES: u32 = 120;

/// One CXL region reported in Venice APOB V2 Group 9 / Type `0x18` (`ApobV2GetCxlDevice`).
#[derive(Debug, Clone, Copy)]
pub struct CxlApobRegion {
    pub base: u64,
    pub size: u64,
    pub socket: u8,
    pub phys_nbio_map: u8,
    pub interleave_ways: u8,
    pub interleave_granularity: u8,
}

impl CxlApobRegion {
    /// Serializes into the 64-byte Venice APOB V2 Group 9 / Type `0x18` entry
    /// consumed by `ApobV2GetCxlDevice` (`status: u16 = 0` at `+0x10`,
    /// `socket: u8` at `+0x14`, `phys_nbio_map: u8` at `+0x16`).
    pub fn to_v2_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0x00..0x08].copy_from_slice(&self.base.to_le_bytes());
        out[0x08..0x10].copy_from_slice(&self.size.to_le_bytes());
        out[0x10..0x12].copy_from_slice(&0u16.to_le_bytes()); // status = 0 (success)
        out[0x14] = self.socket;
        out[0x16] = self.phys_nbio_map;
        out[0x17] = self.interleave_ways;
        out[0x18] = self.interleave_granularity;
        out
    }
}

/// Memory hole types in APOB Group 9 / Type 9 (`MEMORY_HOLE_TYPES`).
#[repr(u32)]
#[derive(Clone, Copy)]
pub enum HoleType {
    Uma = 0,
    Mmio = 1,
    PrivilegedDram = 2,
    Reserved1Tb = 3,
    Reserved1 = 4,
    ReservedSmuFeatures = 8,
    ReservedBios = 11,
    ReservedRasEinj = 15,
}

pub struct MemoryHole {
    pub base: u64,
    pub size: u64,
    pub kind: HoleType,
}

/// Builds a minimal valid APOB image with a Group 9 / Type 9 system memory map
/// and 1 CPU core (Phoenix layout).
pub fn build_apob(top_of_system_memory: u64, holes: &[MemoryHole]) -> Vec<u8> {
    build_apob_for_soc(AmdSoc::Phoenix, top_of_system_memory, holes, 1)
}

/// Builds a minimal valid APOB image with a Group 9 / Type 9 system memory map
/// and `cores` logical cores (Phoenix layout).
pub fn build_apob_with_cores(
    top_of_system_memory: u64,
    holes: &[MemoryHole],
    cores: usize,
) -> Vec<u8> {
    build_apob_for_soc(AmdSoc::Phoenix, top_of_system_memory, holes, cores)
}

/// Builds a SoC-specific APOB image (`Phoenix`, `Siena`/`Genoa` RS, or `Turin` BRH).
pub fn build_apob_for_soc(
    soc: AmdSoc,
    top_of_system_memory: u64,
    holes: &[MemoryHole],
    cores: usize,
) -> Vec<u8> {
    build_apob_for_soc_with_sockets(soc, top_of_system_memory, holes, cores, 1)
}

/// Multi-socket variant of [`build_apob_for_soc`] emitting per-socket CCX
/// core maps (`instance = socket << 8`) and Turin RB order entries.
pub fn build_apob_for_soc_with_sockets(
    soc: AmdSoc,
    top_of_system_memory: u64,
    holes: &[MemoryHole],
    cores: usize,
    sockets: u8,
) -> Vec<u8> {
    let sockets = sockets.max(1);
    let mut out = Vec::new();
    // Header placeholder: signature, version, size, first_entry_offset.
    out.extend_from_slice(APOB_SIGNATURE);
    out.extend_from_slice(&APOB_VERSION.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // patched at end
    out.extend_from_slice(&(APOB_HEADER_SIZE as u32).to_le_bytes());

    // Entry: Group 9 (FABRIC), Type 9 (SYS_MEM_MAP), Instance 0.
    //   +0x00..+0x30: APOB_TYPE_HEADER (group, type, instance, size, 32-byte HMAC)
    //   +0x30: TopOfSystemMemory (u64)
    //   +0x38: NumberOfHoles (u32)
    //   +0x3c: reserved (u32)
    //   +0x40 + i*0x18: MEMORY_HOLE_DESCRIPTOR { base: u64, size: u64, type: u32, pad: u32 }
    let entry_size = (0x40 + holes.len() * 0x18) as u32;
    out.extend_from_slice(&GROUP_FABRIC.to_le_bytes());
    out.extend_from_slice(&TYPE_SYS_MEM_MAP.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // instance 0
    out.extend_from_slice(&entry_size.to_le_bytes());
    out.extend_from_slice(&[0u8; APOB_ENTRY_HEADER_SIZE - 0x10]); // HMAC

    out.extend_from_slice(&top_of_system_memory.to_le_bytes());
    out.extend_from_slice(&(holes.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for hole in holes {
        out.extend_from_slice(&hole.base.to_le_bytes());
        out.extend_from_slice(&hole.size.to_le_bytes());
        out.extend_from_slice(&(hole.kind as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }

    // Entry: Group 3 (CCX), Type 3, Instance 0: CCD logical-to-physical map.
    let core_count = cores.clamp(1, 8);
    let map = match soc {
        // Phoenix ABL emits one CCD, not a server-sized array padded with
        // absent CCDs. The next record immediately follows the 26-byte map.
        AmdSoc::Phoenix => {
            let mut map = vec![0xffu8; 1 + 1 + 8 * 3];
            map[0] = 0; // CCD 0
            map[1] = 0; // Complex 0
            for core in 0..core_count {
                let off = 2 + core * 3;
                map[off] = core as u8;
                map[off + 1] = 1; // Thread 0 present
                map[off + 2] = 0; // Thread 1 absent (no SMT)
            }
            map
        }
        // RS (Siena/Genoa): 12 CCD slots × 0x33 bytes (1 CCD id + 2 complexes × (1 id + 8 cores × 3)).
        AmdSoc::Siena | AmdSoc::Genoa => {
            let mut map = vec![0xffu8; 12 * 0x33];
            map[0] = 0; // CCD 0
            map[1] = 0; // Complex 0
            for core in 0..core_count {
                let off = 2 + core * 3;
                map[off] = core as u8;
                map[off + 1] = 1; // Thread 0 present
                map[off + 2] = 0; // Thread 1 absent
            }
            map
        }
        // BRH (Turin): 16 CCD slots × 0x32 bytes (1 CCD id + 1 complex × (1 id + 16 cores × 3)).
        AmdSoc::Turin => {
            let mut map = vec![0xffu8; 16 * 0x32];
            map[0] = 0; // CCD 0
            map[1] = 0; // Complex 0
            for core in 0..core_count {
                let off = 2 + core * 3;
                map[off] = core as u8;
                map[off + 1] = 1; // Thread 0 present
                map[off + 2] = 0; // Thread 1 absent
            }
            map
        }
    };
    for socket in 0..sockets {
        push_entry(&mut out, GROUP_CCX, 3, u32::from(socket) << 8, &map);
    }

    // Entry: Group 9 (FABRIC), Type 0x13 (APOB_SYS_NPS_INFO_TYPE), Instance 0 (NPS1).
    if soc != AmdSoc::Phoenix {
        let mut nps = vec![0u8; 0x20];
        nps[0] = 1; // RequestedNps = NPS1
        nps[1] = 1; // ActualNps = NPS1
        nps[2] = 1; // MaxAllowableNps = NPS1
        push_entry(&mut out, GROUP_FABRIC, TYPE_SYS_NPS_INFO, 0, &nps);
    }

    // Entry: Group 9 (FABRIC), Type 0x2c (APOB_SYS_RB_ORDER_INFO_TYPE), Instance 0 (Turin BRH).
    // Layout: +0x00 u32 rb_count, +0x04 u32 reserved, +0x08 u8 order[16].
    // Turin programs 512 buses (2 segments) in MMIO_CONF_BASE; reporting all 8 IOSes
    // (starting with PRIMARY_IOS = 4) gives each root bridge 64 buses within one segment.
    if soc == AmdSoc::Turin {
        let mut rb_order = vec![0u8; 0x20];
        rb_order[0..4].copy_from_slice(&8u32.to_le_bytes());
        rb_order[8..16].copy_from_slice(&[4, 0, 1, 2, 3, 5, 6, 7]);
        for socket in 0..sockets {
            push_entry(
                &mut out,
                GROUP_FABRIC,
                TYPE_SYS_RB_ORDER_INFO,
                u32::from(socket) << 8,
                &rb_order,
            );
        }
    }

    // Entry: Group 1 (MEMORY), Type 0x10 (APOB_MEM_GENERAL_CONFIGURATION_INFO_TYPE), Instance 0.
    // Queried by ApobPhxDxe / ApobRsPei / ApobBrhPei / AmdMemRestoreDxeV2.
    push_zero_entry(&mut out, GROUP_MEMORY, 0x10, 0, 0x400);
    // Entry: Group 1 (MEMORY), Type 0x11 (APOB_MEM_DIMM_SPD_DATA_TYPE), Instance 0, and
    // Group 8 (SMBIOS), Type 8 (APOB_SMBIOS_ALL_DATA_TYPE), Instance 0.
    // Required by Turin/Genoa PEI AmdMemDmi to create the 0xA02C DMI heap HOB queried by
    // AmdFabricBrhDxeInit / AmdSmbiosDxe.
    if soc != AmdSoc::Phoenix {
        // 4-byte header (MaxDimmsPerChannel=1, MaxChannelsPerSocket=1) + 1 empty 0x40c SpdRecord.
        let mut spd = vec![0u8; 4 + 0x40c];
        spd[0] = 1;
        spd[1] = 1;
        push_entry(&mut out, GROUP_MEMORY, 17, 0, &spd);

        // APOB_MEM_DMI_HEADER: MemoryType=0x22 (DDR5), TotalPhysicalDimmCount=1, followed by
        // 1 unpopulated 8-byte Position entry (zero-padded to 0x200 bytes).
        let mut dmi = vec![0u8; 0x200];
        dmi[0] = 0x22;
        dmi[1] = 1;
        push_entry(&mut out, GROUP_SMBIOS, 8, 0, &dmi);
    }
    // Entry: Group 7 (GENERAL), Type 1 (APOB_GEN_CONFIGURATION_INFO_TYPE), Instance 0.
    push_zero_entry(&mut out, GROUP_GENERAL, 1, 0, 0x200);
    // Entry: Group 7 (GENERAL), Type 0x1a (APOB_GEN_CONFIG_DATA_TYPE / ActDb), Instance 0.
    // Required by AmdSocSp5RsPei (AgesaInitCfgDb) to initialize the "ACDB" heap buffer
    // before FchSongshanPei/AmdNbioPei/AmdPspPeiV2Rs query ActDb entries.
    if soc != AmdSoc::Phoenix {
        // Payload layout (relative to +0x30):
        //   +0x00: Version (u32 = 1)
        //   +0x04: U8TableOffset (u32 = 0x10)
        //   +0x08: U16TableOffset (u32 = 0x20)
        //   +0x0c: U32TableOffset (u32 = 0x30)
        // Each sub-table header (0x10 bytes): { ver: u16=1, type: u16=(1|2|3), size: u32=0x10, count: u32=0, rsvd: u32=0 }
        let mut actdb = vec![0u8; 0x40];
        actdb[0x00..0x04].copy_from_slice(&1u32.to_le_bytes());
        actdb[0x04..0x08].copy_from_slice(&0x10u32.to_le_bytes());
        actdb[0x08..0x0c].copy_from_slice(&0x20u32.to_le_bytes());
        actdb[0x0c..0x10].copy_from_slice(&0x30u32.to_le_bytes());
        for (i, kind) in [(0x10usize, 1u16), (0x20, 2), (0x30, 3)] {
            actdb[i..i + 2].copy_from_slice(&1u16.to_le_bytes());
            actdb[i + 2..i + 4].copy_from_slice(&kind.to_le_bytes());
            actdb[i + 4..i + 8].copy_from_slice(&0x10u32.to_le_bytes());
        }
        push_entry(&mut out, GROUP_GENERAL, 0x1a, 0, &actdb);
    }

    // Entry: Group 10 (APCB), Type 120 (APOB_APCB_UPDATES_STRUCT_TYPE), Instance 0 (Turin BRH).
    // Queried by openSIL/AGESA SmuGetOpnCorePresenceExBrh for CCD presence/down/SMT/core-disable fuses.
    if soc == AmdSoc::Turin {
        let ccd0_dis = 0xffu32 & !((1u32 << cores.min(8)) - 1);
        let items: [(u32, u32); 19] = [
            (0x2690_210c, 0x0000_0001), // CcdPresentFuse1 (CCD 0 present)
            (0x6bf6_4bcd, 0x0000_0000), // CcdDownFuse (none down)
            (0xe56d_9dfd, 0x0000_0000), // CoreFuse / SMT disable
            (0x25bc_2451, ccd0_dis),    // Mp5CoreDisableList[0]
            (0x43af_61e4, 0x0000_00ff),
            (0x9205_ec2c, 0x0000_00ff),
            (0xa810_a5ec, 0x0000_00ff),
            (0x5d41_6f23, 0x0000_00ff),
            (0x9f73_b7b7, 0x0000_00ff),
            (0x9593_40b7, 0x0000_00ff),
            (0xb1dd_628a, 0x0000_00ff),
            (0xd21f_5de9, 0x0000_00ff),
            (0x2188_b4ff, 0x0000_00ff),
            (0x2564_fa4c, 0x0000_00ff),
            (0x2ff3_7bcd, 0x0000_00ff),
            (0xcf8f_3723, 0x0000_00ff),
            (0x21d9_aece, 0x0000_00ff),
            (0x7963_fac0, 0x0000_00ff),
            (0xd926_5ef2, 0x0000_00ff),
        ];
        // Layout: u32 NumItems, [u8; 4] Reserved, [APCB_ITEM32; 32] Item
        let mut apcb = vec![0u8; 8 + 32 * 8];
        apcb[0..4].copy_from_slice(&(items.len() as u32).to_le_bytes());
        for (i, (token, value)) in items.into_iter().enumerate() {
            let off = 8 + i * 8;
            apcb[off..off + 4].copy_from_slice(&token.to_le_bytes());
            apcb[off + 4..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        push_entry(&mut out, GROUP_APCB, TYPE_APCB_UPDATES, 0, &apcb);
    }

    let total_size = out.len() as u32;
    out[8..12].copy_from_slice(&total_size.to_le_bytes());
    out
}

/// Builds a synthetic SP3 (Rome or Milan) APOB image with:
/// - Group 9 / Type 9 (`SYS_MEM_MAP`)
/// - Group 3 / Type 3 (`APOB_CCD_LOGICAL_TO_PHYSICAL_MAP_TYPE`: 8 CCDs × 2 CCXs × N cores,
///   N=4 on Rome / N=8 on Milan)
/// - Group 9 / Type 0x13 (NPS info) and Type 0x14 (SLink/CXL region info)
/// - Group 1 / Type 0x10 (APCB boot info)
/// - Group 7 / Type 1 (general configuration info)
pub fn build_sp3_apob(
    generation: crate::psp_boot::Sp3Gen,
    top_of_system_memory: u64,
    holes: &[MemoryHole],
    cores: usize,
) -> Vec<u8> {
    build_sp3_apob_with_sockets(generation, top_of_system_memory, holes, cores, 1)
}

/// Multi-socket variant of [`build_sp3_apob`] emitting one CCX core-map entry
/// per socket (`instance = socket << 8`).
pub fn build_sp3_apob_with_sockets(
    generation: crate::psp_boot::Sp3Gen,
    top_of_system_memory: u64,
    holes: &[MemoryHole],
    cores_per_socket: usize,
    sockets: u8,
) -> Vec<u8> {
    let sockets = sockets.max(1);
    let mut out = Vec::new();
    out.extend_from_slice(APOB_SIGNATURE);
    out.extend_from_slice(&APOB_VERSION.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // patched at end
    out.extend_from_slice(&(APOB_HEADER_SIZE as u32).to_le_bytes());

    // Group 9 / Type 9: System memory map
    let entry_size = (0x40 + holes.len() * 0x18) as u32;
    out.extend_from_slice(&GROUP_FABRIC.to_le_bytes());
    out.extend_from_slice(&TYPE_SYS_MEM_MAP.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&entry_size.to_le_bytes());
    out.extend_from_slice(&[0u8; APOB_ENTRY_HEADER_SIZE - 0x10]);

    out.extend_from_slice(&top_of_system_memory.to_le_bytes());
    out.extend_from_slice(&(holes.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for hole in holes {
        out.extend_from_slice(&hole.base.to_le_bytes());
        out.extend_from_slice(&hole.size.to_le_bytes());
        out.extend_from_slice(&(hole.kind as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }

    // Group 3 / Type 3: 8 CCDs × { id; 2 CCXs × { id; N cores × { id, thr[2] } } } per socket
    let per_ccx = match generation {
        crate::psp_boot::Sp3Gen::Rome => 4usize,
        crate::psp_boot::Sp3Gen::Milan => 8usize,
    };
    let core_count = cores_per_socket.clamp(1, per_ccx);
    let mut map = Vec::with_capacity(8 * (1 + 2 * (1 + per_ccx * 3)));
    for ccd in 0..8u8 {
        let on = ccd == 0;
        map.push(if on { 0 } else { 0xff });
        // CCX 0
        map.push(if on { 0 } else { 0xff });
        for c in 0..per_ccx {
            if on && c < core_count {
                map.extend_from_slice(&[c as u8, 1, 0]);
            } else {
                map.extend_from_slice(&[0xff, 0, 0]);
            }
        }
        // CCX 1 (absent)
        map.push(0xff);
        for _ in 0..per_ccx {
            map.extend_from_slice(&[0xff, 0, 0]);
        }
    }
    for socket in 0..sockets {
        push_entry(&mut out, GROUP_CCX, 3, u32::from(socket) << 8, &map);
    }
    // Group 9 / Type 0x13: NPS info (+0x30 RequestedNps=1, +0x31 ActualNps=1 -> 1 domain/socket).
    push_entry(&mut out, GROUP_FABRIC, 0x13, 0, &[1, 1, 0, 0, 0, 0, 0, 0]);
    // Group 9 / Type 0x14: SLink/CXL region info (none present).
    push_zero_entry(&mut out, GROUP_FABRIC, TYPE_SYS_CXL_INFO, 0, 0x100);
    push_zero_entry(&mut out, GROUP_MEMORY, 0x10, 0, 0x400);
    push_zero_entry(&mut out, GROUP_GENERAL, 1, 0, 0x200);

    let total_size = out.len() as u32;
    out[8..12].copy_from_slice(&total_size.to_le_bytes());
    out
}

/// Builds a Zeppelin (Family 17h SP4/SP4r2) APOB image with the groups/types
/// queried by `AmdMemAm4Pei`, `AmdFabricZpPei`, `AmdMemSmbiosV2Pei`,
/// `AmdNbioSmuV9Dxe`, `AmdPspPeiV2/DxeV2`, and `fstart`.
pub fn build_zeppelin_apob(top_of_system_memory: u64, holes: &[MemoryHole]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(APOB_SIGNATURE);
    out.extend_from_slice(&APOB_VERSION.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // patched at end
    out.extend_from_slice(&(APOB_HEADER_SIZE as u32).to_le_bytes());

    // Group 9 / Type 9 (Instance 0): System memory map.
    let mut mem_map = Vec::with_capacity(0x10 + holes.len() * 0x18);
    mem_map.extend_from_slice(&top_of_system_memory.to_le_bytes());
    mem_map.extend_from_slice(&(holes.len() as u32).to_le_bytes());
    mem_map.extend_from_slice(&0u32.to_le_bytes());
    for hole in holes {
        mem_map.extend_from_slice(&hole.base.to_le_bytes());
        mem_map.extend_from_slice(&hole.size.to_le_bytes());
        mem_map.extend_from_slice(&(hole.kind as u32).to_le_bytes());
        mem_map.extend_from_slice(&0u32.to_le_bytes());
    }
    push_entry(&mut out, GROUP_FABRIC, TYPE_SYS_MEM_MAP, 0, &mem_map);

    // Group 1 / Type 2 (Instance 0): Memory general config (memclk = 1333 MHz DDR4-2667).
    let mut mem_cfg = vec![0u8; 0x100];
    mem_cfg[0x04..0x06].copy_from_slice(&1333u16.to_le_bytes());
    mem_cfg[0x06..0x08].copy_from_slice(&1333u16.to_le_bytes());
    push_entry(&mut out, GROUP_MEMORY, 2, 0, &mem_cfg);

    // Group 1 / Type 0x0f (Instance 0): NVDIMM / SMU feature gate info (0x138 bytes).
    push_zero_entry(&mut out, GROUP_MEMORY, 0x0f, 0, 0x138);
    // Group 1 / Type 0x10 (Instance 0): APCB boot info (0x200 bytes).
    push_zero_entry(&mut out, GROUP_MEMORY, 0x10, 0, 0x200);
    // Group 1 / Type 0x11 (Instance 0): SPD/DIMM info (0x884 bytes).
    push_zero_entry(&mut out, GROUP_MEMORY, 0x11, 0, 0x884);
    // Group 1 / Type 0x12 (Instance 0): MBIST results (0x100 bytes).
    push_zero_entry(&mut out, GROUP_MEMORY, 0x12, 0, 0x100);
    // Group 7 / Type 3 (Instance 0): General config info (0x100 bytes).
    push_zero_entry(&mut out, GROUP_GENERAL, 3, 0, 0x100);
    // Group 7 / Type 6 (Instance 0): Event log (count = 0).
    push_zero_entry(&mut out, GROUP_GENERAL, 6, 0, 0x100);
    // Group 8 / Type 8 (Instance 0): SMBIOS memory info.
    push_zero_entry(&mut out, GROUP_SMBIOS, 8, 0, 0x200);

    let total_size = out.len() as u32;
    out[8..12].copy_from_slice(&total_size.to_le_bytes());
    out
}

/// Builds a synthetic AM4 APOB image tailored to `cpu`:
/// - Summit/Pinnacle/Raven/Picasso: Group 9/9 memory map, Group 1/2 memclk,
///   Group 3/1 complex/core topology map, plus Group 1/7/8 records.
/// - Matisse/Vermeer: Group 9/9 memory map, Group 1/2 memclk, Group 3/3 CCD
///   topology map (4 cores/CCX on Matisse, 8 cores/CCX on Vermeer), Group 9/0x13 NPS1.
/// - Renoir/Cezanne: Group 9/9 memory map, Group 1/2 memclk, Group 3/3 1-CCD
///   topology map (4 cores/CCX on Renoir, 8 cores/CCX on Cezanne), Group 9/0x13 NPS1.
pub fn build_am4_apob(
    cpu: crate::psp_boot::Am4Cpu,
    top_of_system_memory: u64,
    holes: &[MemoryHole],
    cores: usize,
) -> Vec<u8> {
    use crate::psp_boot::Am4Cpu;

    let mut out = Vec::new();
    out.extend_from_slice(APOB_SIGNATURE);
    out.extend_from_slice(&APOB_VERSION.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // patched at end
    out.extend_from_slice(&(APOB_HEADER_SIZE as u32).to_le_bytes());

    // Group 9 / Type 9 (Instance 0): System memory map.
    let mut mem_map = Vec::with_capacity(0x10 + holes.len() * 0x18);
    mem_map.extend_from_slice(&top_of_system_memory.to_le_bytes());
    mem_map.extend_from_slice(&(holes.len() as u32).to_le_bytes());
    mem_map.extend_from_slice(&0u32.to_le_bytes());
    for hole in holes {
        mem_map.extend_from_slice(&hole.base.to_le_bytes());
        mem_map.extend_from_slice(&hole.size.to_le_bytes());
        mem_map.extend_from_slice(&(hole.kind as u32).to_le_bytes());
        mem_map.extend_from_slice(&0u32.to_le_bytes());
    }
    push_entry(&mut out, GROUP_FABRIC, TYPE_SYS_MEM_MAP, 0, &mem_map);

    // Group 1 / Type 2 (Instance 0): Memory general config (DDR4 memclk +
    // populated channel row at entry+0xd4 / payload+0xa4 for ApobGetMemGeneralParameterSsp/Rn).
    let memclk: u16 = match cpu {
        Am4Cpu::Summit | Am4Cpu::Pinnacle | Am4Cpu::Raven | Am4Cpu::Picasso => 1333,
        Am4Cpu::Matisse | Am4Cpu::Renoir | Am4Cpu::Vermeer | Am4Cpu::Cezanne => 1600,
    };
    let mut mem_cfg = vec![0u8; 0x140];
    mem_cfg[0x04..0x06].copy_from_slice(&memclk.to_le_bytes());
    mem_cfg[0x06..0x08].copy_from_slice(&memclk.to_le_bytes());
    mem_cfg[0xa4] = 1; // channel 0 populated (entry+0xd4 != 0)
    push_entry(&mut out, GROUP_MEMORY, 2, 0, &mem_cfg);

    // Fill CCX 0 first so physical core `ccx * cores_per_ccx + slot` matches the
    // contiguous SMN core-disable fuse and APIC IDs in `am4.rs`.
    let core_count = cores.clamp(1, cpu.max_cores());
    let per_ccx = {
        let ccx0 = core_count.min(cpu.cores_per_ccx());
        [ccx0, core_count - ccx0]
    };

    match cpu {
        Am4Cpu::Summit | Am4Cpu::Pinnacle | Am4Cpu::Raven | Am4Cpu::Picasso => {
            // Group 3 / Type 1: ZP/RV complex map (2 complexes × 0x0d bytes:
            // phys_complex + 4 × { phys_core, thread0_en, thread1_en }).
            let mut map = Vec::with_capacity(2 * 0x0d);
            for (ccx, &ccx_cores) in per_ccx.iter().enumerate() {
                if ccx_cores > 0 {
                    map.push(ccx as u8);
                    for c in 0..4u8 {
                        if usize::from(c) < ccx_cores {
                            map.extend_from_slice(&[c, 1, 0]);
                        } else {
                            map.extend_from_slice(&[0xff, 0, 0]);
                        }
                    }
                } else {
                    map.extend_from_slice(&[0xff; 0x0d]);
                }
            }
            push_entry(&mut out, GROUP_CCX, 1, 0, &map);
        }
        Am4Cpu::Matisse | Am4Cpu::Vermeer | Am4Cpu::Renoir | Am4Cpu::Cezanne => {
            // Group 3 / Type 3: SSP/RN CCD map (8 CCDs × 2 CCXs × 8 core slots = 0x198 bytes).
            // SmuV11/SmuV12 GetCoreTopologyOnDie always strides by 0x19 bytes/CCX (1 + 8*3).
            const SLOTS_PER_CCX: usize = 8;
            let mut map = Vec::with_capacity(8 * (1 + 2 * (1 + SLOTS_PER_CCX * 3)));
            for ccd in 0..8u8 {
                let on = ccd == 0;
                map.push(if on { 0 } else { 0xff });
                for (ccx, &ccx_cores) in per_ccx.iter().enumerate() {
                    let ccx_on = on && ccx_cores > 0;
                    map.push(if ccx_on { ccx as u8 } else { 0xff });
                    for slot in 0..SLOTS_PER_CCX {
                        if ccx_on && slot < ccx_cores {
                            map.extend_from_slice(&[slot as u8, 1, 0]);
                        } else {
                            map.extend_from_slice(&[0xff, 0, 0]);
                        }
                    }
                }
            }
            push_entry(&mut out, GROUP_CCX, 3, 0, &map);
            push_entry(
                &mut out,
                GROUP_FABRIC,
                TYPE_SYS_NPS_INFO,
                0,
                &[1, 1, 1, 0, 0, 0, 0, 0],
            );
        }
    }

    push_zero_entry(&mut out, GROUP_MEMORY, 0x0f, 0, 0x138);
    push_zero_entry(&mut out, GROUP_MEMORY, 0x10, 0, 0x400);
    push_zero_entry(&mut out, GROUP_MEMORY, 0x11, 0, 0x884);
    push_zero_entry(&mut out, GROUP_MEMORY, 0x12, 0, 0x100);
    push_zero_entry(&mut out, GROUP_GENERAL, 1, 0, 0x200);
    push_zero_entry(&mut out, GROUP_GENERAL, 3, 0, 0x100);
    push_zero_entry(&mut out, GROUP_GENERAL, 6, 0, 0x100);
    push_zero_entry(&mut out, GROUP_SMBIOS, 8, 0, 0x200);

    let total_size = out.len() as u32;
    out[8..12].copy_from_slice(&total_size.to_le_bytes());
    out
}

fn push_entry(out: &mut Vec<u8>, group: u32, kind: u32, instance: u32, data: &[u8]) {
    let total_size = (APOB_ENTRY_HEADER_SIZE + data.len()) as u32;
    out.extend_from_slice(&group.to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&instance.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.resize(out.len() + APOB_ENTRY_HEADER_SIZE - 0x10, 0);
    out.extend_from_slice(data);
}

fn push_zero_entry(out: &mut Vec<u8>, group: u32, kind: u32, instance: u32, total_size: u32) {
    assert!(total_size as usize >= APOB_ENTRY_HEADER_SIZE);
    out.extend_from_slice(&group.to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&instance.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.resize(out.len() + total_size as usize - 0x10, 0);
}
